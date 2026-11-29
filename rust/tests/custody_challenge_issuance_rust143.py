#!/usr/bin/env python3
"""RUST-143 — bounded three-root challenge issuance and signed custody HOLD.

RUST-142 signed local checkpoints are the source. Issuance is locally
committed; a claimant-supplied response never proves independently acquired
custody. Cross-epoch reuse is retained, not silently filtered.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from highwater_custody_continuity_rust142 import validate as validate142,verify_signed as verify142
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST143_INDEPENDENT_CUSTODY_CHALLENGE_V1"
HOLD="HOLD_INDEPENDENT_CUSTODY_CHALLENGE_UNVERIFIED"
ZERO="0"*64
CAP=1024
DIMENSIONS=("controller","signer","root","network","acquisition")
CHALLENGE=("witness_id","issuer_id","session_id","nonce_sha256",
           "source_ancestry","issuance_sha256","response_sha256",
           "response_origin","independent_acquisition_verified")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(ch in "0123456789abcdef" for ch in value),
         "lowercase SHA-256 required")
    return value

def identity(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "nonempty bounded identity required")
    return value

def issuance_body(witness_id,issuer_id,session_id,nonce,source_head,ancestry):
    identity(witness_id);identity(issuer_id);identity(session_id)
    sha(nonce);sha(source_head)
    need(isinstance(ancestry,dict) and set(ancestry)==set(DIMENSIONS),
         "five-dimensional source ancestry required")
    for key in DIMENSIONS:sha(ancestry[key])
    return {"domain":DOMAIN,"witness_id":witness_id,"issuer_id":issuer_id,
            "session_id":session_id,"nonce_sha256":nonce,
            "source_head_sha256":source_head,"source_ancestry":ancestry}

def issue(history,requests):
    source_head=validate142(history)
    need(bool(history),"cannot issue from empty source history")
    need(isinstance(requests,list) and len(requests)==3,
         "exactly three witness challenges required")
    rows=[]
    for request in requests:
        need(isinstance(request,dict) and set(request)=={
             "witness_id","issuer_id","session_id","nonce_sha256",
             "source_ancestry"},"challenge request schema mismatch")
        body=issuance_body(request["witness_id"],request["issuer_id"],
                           request["session_id"],request["nonce_sha256"],
                           source_head,request["source_ancestry"])
        rows.append({**request,"issuance_sha256":digest(body),
                     "response_sha256":None,"response_origin":"NOT_OBSERVED",
                     "independent_acquisition_verified":False})
    return rows

def bind_response(source_head,item,receipt):
    validate_challenge(source_head,item)
    need(item["response_sha256"] is None,
         "single-use issuance cannot overwrite response")
    need(isinstance(receipt,dict) and set(receipt)=={
         "issuance_sha256","signed_source_head_sha256","response_sha256",
         "origin","independent_acquisition_verified"},
         "claimant response schema mismatch")
    need(receipt["origin"]=="CLAIMANT_SUPPLIED"
         and receipt["independent_acquisition_verified"] is False,
         "unearned external witness authority")
    need(receipt["issuance_sha256"]==item["issuance_sha256"]
         and receipt["signed_source_head_sha256"]==source_head,
         "claimed response bound to wrong issuance or source")
    expected=digest({"domain":DOMAIN,"issuance_sha256":item["issuance_sha256"],
                     "signed_source_head_sha256":source_head})
    need(sha(receipt["response_sha256"])==expected,
         "claimant response commitment mismatch")
    return {**item,"response_sha256":expected,
            "response_origin":"CLAIMANT_SUPPLIED",
            "independent_acquisition_verified":False}

def validate_challenge(source_head,item):
    sha(source_head)
    need(isinstance(item,dict) and set(item)==set(CHALLENGE),
         "challenge entry shape mismatch")
    body=issuance_body(item["witness_id"],item["issuer_id"],
                       item["session_id"],item["nonce_sha256"],
                       source_head,item["source_ancestry"])
    need(sha(item["issuance_sha256"])==digest(body),
         "issuance commitment rewritten")
    need(item["independent_acquisition_verified"] is False,
         "source custody cannot be self-qualified")
    if item["response_sha256"] is None:
        need(item["response_origin"]=="NOT_OBSERVED",
             "unobserved response origin mismatch")
    else:
        expected=digest({"domain":DOMAIN,"issuance_sha256":item["issuance_sha256"],
                         "signed_source_head_sha256":source_head})
        need(item["response_origin"]=="CLAIMANT_SUPPLIED"
             and sha(item["response_sha256"])==expected,
             "untrusted claimant response binding invalid")

def validate_observation(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_head_sha256","source_history_sha256","challenges",
         "source_signature_receipt_sha256","source_signer_pin"},
         "challenge observation schema mismatch")
    head=sha(obs["source_head_sha256"])
    sha(obs["source_history_sha256"])
    sha(obs["source_signature_receipt_sha256"])
    sha(obs["source_signer_pin"])
    rows=obs["challenges"]
    need(isinstance(rows,list) and len(rows)==3,
         "three challenges required")
    for row in rows:validate_challenge(head,row)

def correlations(history,obs):
    seen=[row for prior in history for row in prior["observation"]["challenges"]]
    flags=set()
    curr=obs["challenges"]
    for i,a in enumerate(curr):
        for b in curr[i+1:]+seen:
            for key,label in (
                ("witness_id","REUSED_WITNESS_ID"),
                ("issuer_id","SHARED_CHALLENGE_ISSUER"),
                ("session_id","REUSED_ACQUISITION_SESSION"),
                ("nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("issuance_sha256","REPLAYED_ISSUANCE_COMMITMENT"),
                ("response_sha256","REPLAYED_CLAIMANT_RESPONSE")):
                if a[key] is not None and a[key]==b[key]:flags.add(label)
            for dimension in DIMENSIONS:
                if a["source_ancestry"][dimension]==b["source_ancestry"][dimension]:
                    flags.add("SHARED_"+dimension.upper()+"_ANCESTRY")
    for prior in history:
        past=prior["observation"]
        if past["source_head_sha256"]==obs["source_head_sha256"]:
            flags.add("REPLAYED_SIGNED_CUSTODY_HIGHWATER")
        if past["source_signature_receipt_sha256"]==obs["source_signature_receipt_sha256"]:
            flags.add("REUSED_SOURCE_SIGNATURE_RECEIPT")
        if past["source_signer_pin"]==obs["source_signer_pin"]:
            flags.add("REUSED_SOURCE_SIGNER")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only challenge history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "challenge history row schema invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "append-only challenge history rewritten")
        validate_observation(row["observation"])
        need(row["retained_conflicts"]==correlations(history[:index],row["observation"]),
             "challenge replay conflict history erased")
        need(row["authority_hold"] is True,"unearned authority in challenge ledger")
        head=row["entry_sha256"]
    return head

def append(history,source_history,source_signed,challenges,
           source_verifier=verify_key_and_signature):
    head=validate(history)
    need(len(history)<CAP,"challenge history full; no overwrite")
    source_head=validate142(source_history)
    need(bool(source_history),"empty highwater custody source")
    payload,receipt=verify142(source_history,source_signed,source_verifier)
    need(payload["head_sha256"]==source_head,"source checkpoint not latest supplied history")
    obs={"source_head_sha256":source_head,
         "source_history_sha256":digest(source_history),
         "challenges":challenges,
         "source_signature_receipt_sha256":sha(receipt),
         "source_signer_pin":payload["signer_pin"]}
    validate_observation(obs)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":correlations(history,obs),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"cannot sign empty challenge history")
    return {"phase":"RUST-143","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":r["index"],"conflicts":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"release_authorized":False,
            "recovery_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed custody challenge checkpoint required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,
         "signed custody challenge checkpoint rewritten")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,old_signed,new_signed,
          verifier=verify_key_and_signature):
    old=validate(previous);new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "custody challenge history rollback or modified prefix")
    a,old_receipt=verify_signed(previous,old_signed,verifier)
    b,new_receipt=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "custody challenge history predecessor invalid")
    need(a["signer_pin"]!=b["signer_pin"]
         and a["nonce_sha256"]!=b["nonce_sha256"],
         "signer/nonce replay across signed custody epochs")
    return {"phase":"RUST-143","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "previous_signature_receipt_sha256":old_receipt,
            "current_signature_receipt_sha256":new_receipt,
            "history_sha256":b["history_sha256"],
            "retained_conflicts_sha256":b["retained_conflicts_sha256"],
            "issued_challenges_retained":True,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-143",
            "status":"HOLD_MISSING_INDEPENDENT_CUSTODY_CHALLENGE",
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for name in ("previous","current","old-signed","new-signed"):
        parser.add_argument("--"+name)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    fields=(args.previous,args.current,args.old_signed,args.new_signed)
    need(all(fields) or not any(fields),"partial signed custody challenge inputs")
    if all(fields):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(read(args.previous),read(args.current),
                     read(args.old_signed),read(args.new_signed))
    else:result=missing()
    output=Path(args.output);output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("x",encoding="utf-8") as file:
        json.dump(result,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-143 HOLD: independent witness custody missing")

if __name__=="__main__":main()
