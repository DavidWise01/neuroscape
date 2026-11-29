#!/usr/bin/env python3
"""RUST-149 — immutable reconsideration of rejected independent witnesses.

The source is a validated RUST-148 rejection history. New claimant evidence is
reviewed but cannot overturn old rejections or qualify independent custody.
Approval requires a separately specified trusted external verifier in a future
phase; local signatures and provider declarations are not sufficient.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need
from admission_rejection_continuity_rust148 import validate as validate148, verify_signed as verify148

DOMAIN="NEUROSCAPE_RUST149_REJECTION_RECONSIDERATION_V1"
HOLD="HOLD_RECONSIDERATION_EXTERNAL_INDEPENDENCE_UNVERIFIED"
ZERO="0"*64
CAP=1024
ROOTS=("controller","signer","root","network","acquisition")
FIELDS={"witness_id","rejected_candidate_sha256","rejected_receipt_sha256",
        "rejected_source_head_sha256","new_evidence_sha256",
        "review_nonce_sha256","claimed_provider_id","source_ancestry",
        "independent_acquisition_claimed","external_attestation_verified",
        "reversal_authorized"}
DENIALS=("EXTERNALLY_AUTHENTICATED_SOURCE_ABSENT",
         "INDEPENDENT_CUSTODY_UNPROVEN",
         "ORIGINAL_REJECTION_IMMUTABLE")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase SHA256 required")
    return value

def ident(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "bounded identity required")
    return value

def make_claim(refused,index):
    return {"witness_id":refused["witness_id"],
            "rejected_candidate_sha256":refused["candidate_sha256"],
            "rejected_receipt_sha256":refused["source_receipt_sha256"],
            "rejected_source_head_sha256":refused["source_head_sha256"],
            "new_evidence_sha256":digest({
                "domain":DOMAIN,"candidate":refused["candidate_sha256"],
                "review_attempt":index}),
            "review_nonce_sha256":digest({"nonce":"review-"+str(index)}),
            "claimed_provider_id":"claimant-"+str(index),
            "source_ancestry":dict(refused["source_ancestry"]),
            "independent_acquisition_claimed":False,
            "external_attestation_verified":False,
            "reversal_authorized":False}

def review(refused,item):
    need(isinstance(item,dict) and set(item)==FIELDS,
         "reconsideration evidence schema mismatch")
    for key in ("witness_id","claimed_provider_id"):ident(item[key])
    for key in ("rejected_candidate_sha256","rejected_receipt_sha256",
                "rejected_source_head_sha256","new_evidence_sha256",
                "review_nonce_sha256"):sha(item[key])
    provenance=item["source_ancestry"]
    need(isinstance(provenance,dict) and set(provenance)==set(ROOTS),
         "five-dimensional provenance required")
    for value in provenance.values():sha(value)
    for source_key,new_key in (
        ("witness_id","witness_id"),
        ("candidate_sha256","rejected_candidate_sha256"),
        ("source_receipt_sha256","rejected_receipt_sha256"),
        ("source_head_sha256","rejected_source_head_sha256")):
        need(refused[source_key]==item[new_key],
             "reconsideration is detached from frozen rejection")
    need(refused["admission_status"]=="REJECT_INDEPENDENT_CUSTODY"
         and provenance==refused["source_ancestry"],
         "historical rejection or ancestry reclassified")
    for flag in ("independent_acquisition_claimed",
                 "external_attestation_verified","reversal_authorized"):
        need(item[flag] is False,"unverified external witness promotion")
    return {**item,"review_evidence_sha256":digest(item),
            "review_status":"HOLD_NO_AUTHENTICATED_EXTERNAL_EVIDENCE",
            "retained_denials":list(DENIALS)}

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_head_sha256","source_history_sha256",
         "source_conflicts_sha256","source_signature_receipt_sha256",
         "refusals","reviews"},
         "reconsideration observation schema mismatch")
    for key in ("source_head_sha256","source_history_sha256",
                "source_conflicts_sha256","source_signature_receipt_sha256"):
        sha(obs[key])
    need(isinstance(obs["refusals"],list) and len(obs["refusals"])==3
         and isinstance(obs["reviews"],list) and len(obs["reviews"])==3,
         "exactly three frozen refusals and reviews required")
    for refusal,reviewed in zip(obs["refusals"],obs["reviews"]):
        plain={key:value for key,value in reviewed.items()
               if key not in ("review_evidence_sha256","review_status",
                              "retained_denials")}
        expected=review(refusal,plain)
        need(reviewed==expected,"review evidence or mandatory denial rewritten")

def observe(source_history,signed_source,claims,verifier):
    root=validate148(source_history)
    need(bool(source_history),"missing RUST-148 rejection history")
    payload,receipt=verify148(source_history,signed_source,verifier)
    need(payload["head_sha256"]==root
         and payload["independently_admitted_witnesses"]==0,
         "reconsideration source promoted or mismatched")
    refused=source_history[-1]["observation"]["decisions"]
    need(isinstance(claims,list) and len(claims)==3,
         "three reconsideration claims required")
    reviewed=[review(r,c) for r,c in zip(refused,claims)]
    return {"source_head_sha256":root,
            "source_history_sha256":digest(source_history),
            "source_conflicts_sha256":payload["retained_conflicts_sha256"],
            "source_signature_receipt_sha256":sha(receipt),
            "refusals":[dict(r) for r in refused],
            "reviews":reviewed}

def correlations(history,obs):
    flags={"PRIOR_REJECTION_REMAINS_EFFECTIVE"}
    for prior in history:
        past=prior["observation"]
        if obs["source_head_sha256"]==past["source_head_sha256"]:
            flags.add("REUSED_REJECTION_HISTORY_HEAD")
        if obs["source_signature_receipt_sha256"]==past["source_signature_receipt_sha256"]:
            flags.add("REPLAYED_REJECTION_SIGNATURE_RECEIPT")
        for a in obs["reviews"]:
            for b in past["reviews"]:
                for key,label in (
                    ("witness_id","REUSED_WITNESS"),
                    ("rejected_candidate_sha256","RECONSIDERED_SAME_REJECTION"),
                    ("rejected_receipt_sha256","REINTRODUCED_REFUSED_RECEIPT"),
                    ("new_evidence_sha256","REPLAYED_NEW_EVIDENCE"),
                    ("review_nonce_sha256","REPLAYED_REVIEW_NONCE"),
                    ("claimed_provider_id","REUSED_CLAIMED_PROVIDER"),
                    ("review_evidence_sha256","REPLAYED_REVIEW_EVIDENCE")):
                    if a[key]==b[key]:flags.add(label)
                for root in ROOTS:
                    if a["source_ancestry"][root]==b["source_ancestry"][root]:
                        flags.add("SHARED_"+root.upper()+"_ANCESTRY")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only reconsideration history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "reconsideration row schema invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "reconsideration chain rewritten")
        observation_shape(row["observation"])
        need(row["retained_conflicts"]==correlations(history[:index],row["observation"]),
             "historical reconsideration conflicts removed")
        need(row["authority_hold"] is True,"review promoted witness authority")
        head=row["entry_sha256"]
    return head

def append(history,source_history,signed_source,claims,
           verifier=verify_key_and_signature):
    head=validate(history)
    need(len(history)<CAP,"reconsideration capacity reached")
    obs=observe(source_history,signed_source,claims,verifier)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":correlations(history,obs),
          "authority_hold":True}
    out=history+[{**body,"entry_sha256":digest(body)}]
    validate(out)
    return out

def report(history):
    head=validate(history)
    need(bool(history),"cannot qualify empty reconsideration history")
    return {"phase":"RUST-149","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "conflicts_sha256":digest([
                {"index":r["index"],"conflicts":r["retained_conflicts"]}
                for r in history]),
            "reconsideration_requests":3,
            "historical_rejections_preserved":True,
            "independently_admitted_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-149",
            "status":"HOLD_MISSING_AUTHENTICATED_RECONSIDERATION_EVIDENCE",
            "reconsideration_requests":0,
            "historical_rejections_preserved":True,
            "independently_admitted_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for key in ("previous","source-history","signed-source","claims"):
        p.add_argument("--"+key)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    supplied=(args.previous,args.source_history,args.signed_source,args.claims)
    need(all(supplied) or not any(supplied),"partial reconsideration inputs")
    if all(supplied):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=report(append(load(args.previous),load(args.source_history),
                             load(args.signed_source),load(args.claims)))
    else:result=missing()
    target=Path(args.output);target.parent.mkdir(parents=True,exist_ok=True)
    with target.open("x",encoding="utf-8") as file:
        json.dump(result,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-149 HOLD: independent external witness requalification absent")
if __name__=="__main__":main()
