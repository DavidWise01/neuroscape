#!/usr/bin/env python3
"""RUST-157 — witness identity rotation and cross-session conservation finality.

Three claimant witness aliases are tracked by immutable source ancestry and
response fingerprints. Aliases cannot hide repeated acquisition, source, or
challenge evidence. Source history advances append-only, never authorizing
external witness authentication, fork selection, recovery, or release.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need
from witness_conservation_continuity_rust156 import (
    validate as validate156,verify_signed as verify156)

DOMAIN="NEUROSCAPE_RUST157_WITNESS_ROTATION_FINALITY_V1"
HOLD="HOLD_WITNESS_ROTATION_INDEPENDENCE_UNVERIFIED"
ZERO="0"*64
CAP=1024
CLAIM_FIELDS={"slot","witness_alias","custodian_alias","previous_alias_sha256",
              "source_challenge_sha256","source_response_sha256",
              "source_inventory_sha256","source_head_sha256",
              "source_epoch_count","acquisition_nonce_sha256",
              "acquisition_session_id","external_identity_verified",
              "independent_custody_verified","fork_selected","release_authorized"}
ROOTS=("rejected_claims","revocation_roots","ancestry_roots","conflict_flags")
def digest(obj):return hashlib.sha256(canonical(obj)).hexdigest()
def sha(s):
    need(isinstance(s,str) and len(s)==64 and all(c in "0123456789abcdef" for c in s),
         "lowercase SHA-256 required")
    return s
def ident(s):
    need(isinstance(s,str) and 0<len(s)<=128,"bounded nonempty identity required")
    return s

def source_view(source,signed,verifier):
    validate156(source)
    need(bool(source),"missing signed RUST-156 history")
    payload,receipt=verify156(source,signed,verifier)
    need(payload["head_sha256"]==source[-1]["entry_sha256"]
         and payload["independent_witnesses_verified"]==0
         and payload["fork_selected"] is False,
         "upstream independent witness authority unearned")
    last=source[-1]["observation"]
    return {"source_head_sha256":payload["head_sha256"],
            "source_history_sha256":payload["history_sha256"],
            "source_signature_receipt_sha256":sha(receipt),
            "source_epoch_count":len(source),
            "conservation_epoch_count":last["source_view"]["source_epoch_count"],
            "inventory_roots":{k:last["source_view"]["retained_sha256"][k] for k in ROOTS},
            "source_slot_sha256":[digest(c) for c in last["challenges"]]}

def candidate(slot,source,epoch,alias=None,previous_alias=None):
    row=source["challenges"][slot]
    return {"slot":slot,
            "witness_alias":alias or "claimant-witness-%d-%d"%(epoch,slot),
            "custodian_alias":"claimant-custodian-%d-%d"%(epoch,slot),
            "previous_alias_sha256":digest(previous_alias) if previous_alias else ZERO,
            "source_challenge_sha256":digest(row),
            "source_response_sha256":row["response_sha256"],
            "source_inventory_sha256":row["inventory_sha256"],
            "source_head_sha256":source["source_view"]["source_head_sha256"],
            "source_epoch_count":source["source_view"]["source_epoch_count"],
            "acquisition_nonce_sha256":digest({"epoch":epoch,"slot":slot,"purpose":DOMAIN}),
            "acquisition_session_id":"claimant-session-%d-%d"%(epoch,slot),
            "external_identity_verified":False,
            "independent_custody_verified":False,
            "fork_selected":False,
            "release_authorized":False}

def inspect(claim,slot,source,previous):
    need(isinstance(claim,dict) and set(claim)==CLAIM_FIELDS,"rotation claim shape")
    need(type(claim["slot"]) is int and claim["slot"]==slot,"slot remapping rejected")
    for key in ("witness_alias","custodian_alias","acquisition_session_id"):ident(claim[key])
    for key in ("previous_alias_sha256","source_challenge_sha256",
                "source_response_sha256","source_inventory_sha256",
                "source_head_sha256","acquisition_nonce_sha256"):sha(claim[key])
    need(type(claim["source_epoch_count"]) is int
         and claim["source_epoch_count"]==source["source_view"]["source_epoch_count"],
         "source challenge epoch mismatch")
    base=source["challenges"][slot]
    need(claim["source_challenge_sha256"]==digest(base)
         and claim["source_response_sha256"]==base["response_sha256"]
         and claim["source_inventory_sha256"]==base["inventory_sha256"]
         and claim["source_head_sha256"]==source["source_view"]["source_head_sha256"],
         "source-bound challenge altered")
    need(all(claim[k] is False for k in (
         "external_identity_verified","independent_custody_verified",
         "fork_selected","release_authorized")),"unverified witness promoted")
    if previous is None:
        need(claim["previous_alias_sha256"]==ZERO,
             "unexpected ancestor on initial identity")
    else:
        old=previous["observation"]["claims"][slot]
        need(claim["previous_alias_sha256"]==digest(old["witness_alias"]),
             "rotated identity not chained to preceding alias")
    return {**claim,"claim_sha256":digest(claim),
            "status":"HOLD_CLAIMANT_IDENTITY_NOT_AUTHENTICATED"}

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={"source","claims","conserved_roots"},
         "rotation observation malformed")
    source=obs["source"]
    need(isinstance(source,dict) and set(source)=={
         "source_head_sha256","source_history_sha256",
         "source_signature_receipt_sha256","source_epoch_count",
         "conservation_epoch_count","inventory_roots","source_slot_sha256"},
         "signed source schema mismatch")
    for k in ("source_head_sha256","source_history_sha256",
              "source_signature_receipt_sha256"):sha(source[k])
    for k in ("source_epoch_count","conservation_epoch_count"):
        need(type(source[k]) is int and 0<source[k]<=CAP,
             "unbounded source epoch")
    need(isinstance(source["inventory_roots"],dict)
         and set(source["inventory_roots"])==set(ROOTS),
         "missing conservation dimensions")
    for value in source["inventory_roots"].values():sha(value)
    need(isinstance(source["source_slot_sha256"],list)
         and len(source["source_slot_sha256"])==3,
         "source challenge slots invalid")
    for value in source["source_slot_sha256"]:sha(value)
    need(obs["conserved_roots"]==source["inventory_roots"],
         "conserved roots mismatch")
    claims=obs["claims"]
    need(isinstance(claims,list) and len(claims)==3,
         "exactly three witness claims required")
    need(len({c.get("witness_alias") for c in claims})==3,
         "duplicate witness aliases")
    need(len({c.get("acquisition_nonce_sha256") for c in claims})==3,
         "duplicate acquisition nonce")
    for i,item in enumerate(claims):
        need(isinstance(item,dict) and set(item)==CLAIM_FIELDS|{
             "claim_sha256","status"},"retained witness rotation schema")
        raw={k:item[k] for k in CLAIM_FIELDS}
        need(type(raw["slot"]) is int and raw["slot"]==i,
             "retained witness slot changed")
        need(item["claim_sha256"]==digest(raw)
             and item["status"]=="HOLD_CLAIMANT_IDENTITY_NOT_AUTHENTICATED",
             "rotation claim commitment or HOLD rewritten")
        need(raw["source_challenge_sha256"]==source["source_slot_sha256"][i]
             and raw["source_head_sha256"]==source["source_head_sha256"]
             and raw["source_epoch_count"]==source["conservation_epoch_count"],
             "retained source challenge binding lost")
        for key in ("external_identity_verified","independent_custody_verified",
                    "fork_selected","release_authorized"):
            need(raw[key] is False,"retained external witness promoted")
        for key in ("previous_alias_sha256","source_challenge_sha256",
                    "source_response_sha256","source_inventory_sha256",
                    "source_head_sha256","acquisition_nonce_sha256"):sha(raw[key])
        for key in ("witness_alias","custodian_alias","acquisition_session_id"):ident(raw[key])

def conflicts(history,obs):
    flags={"INDEPENDENT_EXTERNAL_WITNESS_IDENTITY_UNVERIFIED"}
    current=obs["claims"]
    prior=[c for row in history for c in row["observation"]["claims"]]
    for i,a in enumerate(current):
        for b in current[i+1:]+prior:
            for key,label in (
                ("witness_alias","REUSED_WITNESS_ALIAS"),
                ("custodian_alias","REUSED_CUSTODIAN_ALIAS"),
                ("acquisition_session_id","REPLAYED_ACQUISITION_SESSION"),
                ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                ("source_challenge_sha256","REPLAYED_SOURCE_CHALLENGE"),
                ("source_response_sha256","REPLAYED_RESPONSE_FINGERPRINT"),
                ("source_inventory_sha256","COPIED_CONSERVATION_INVENTORY"),
                ("claim_sha256","REPLAYED_ROTATION_CLAIM")):
                if a[key]==b[key]:flags.add(label)
    if history:
        old=history[-1]["observation"]["source"]
        source=obs["source"]
        if old["source_head_sha256"]==source["source_head_sha256"]:
            flags.add("REUSED_SIGNED_SOURCE_HIGHWATER")
        if old["source_signature_receipt_sha256"]==source["source_signature_receipt_sha256"]:
            flags.add("REPLAYED_SIGNED_SOURCE_RECEIPT")
    return sorted(flags)

def continuity(history,obs):
    if not history:return
    old=history[-1]["observation"]
    source=obs["source"];prior=old["source"]
    need(source["source_epoch_count"]>=prior["source_epoch_count"],
         "signed witness continuity source rolled backward")
    if source["source_epoch_count"]==prior["source_epoch_count"]:
        need(source["source_head_sha256"]==prior["source_head_sha256"]
             and source["source_history_sha256"]==prior["source_history_sha256"],
             "same-epoch source fork substitution")
    for i,item in enumerate(obs["claims"]):
        need(item["previous_alias_sha256"]==digest(old["claims"][i]["witness_alias"]),
             "identity-rotation ancestry lost")
    need(source["conservation_epoch_count"]>=prior["conservation_epoch_count"],
         "conservation epoch rolled backward")
    if source["conservation_epoch_count"]==prior["conservation_epoch_count"]:
        need(obs["conserved_roots"]==old["conserved_roots"],
             "conservation roots changed at fixed epoch")

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only rotation ledger required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "rotation ledger row invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "witness rotation history SHA256 chain rewritten")
        observation_shape(row["observation"])
        continuity(history[:index],row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:index],row["observation"]),
             "rotated witness replay conflicts erased")
        need(row["authority_hold"] is True,"unauthorized witness release")
        head=row["entry_sha256"]
    return head

def append(history,source,signed,claims,verifier=verify_key_and_signature):
    head=validate(history)
    need(len(history)<CAP,"witness continuity ledger at capacity")
    view=source_view(source,signed,verifier)
    need(isinstance(claims,list) and len(claims)==3,
         "three witness identity claims required")
    previous=history[-1] if history else None
    latest=source[-1]["observation"]
    rows=[inspect(c,i,latest,previous) for i,c in enumerate(claims)]
    obs={"source":view,"claims":rows,"conserved_roots":dict(view["inventory_roots"])}
    observation_shape(obs)
    continuity(history,obs)
    if previous:
        i=previous["observation"]["source"]["source_epoch_count"]
        need(len(source)>=i
             and source[i-1]["entry_sha256"]==
             previous["observation"]["source"]["source_head_sha256"],
             "source highwater ancestry is a fork")
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    out=history+[{**body,"entry_sha256":digest(body)}]
    validate(out)
    return out

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"cannot sign empty rotation history")
    return {"phase":"RUST-157","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":row["index"],"flags":row["retained_conflicts"]}
                for row in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed witness rotation checkpoint missing")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed rotation checkpoint altered")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def report(history):
    head=validate(history)
    need(bool(history),"empty rotation history cannot qualify")
    return {"phase":"RUST-157","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "witness_slots":3,"independent_witnesses_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-157",
            "status":"HOLD_MISSING_INDEPENDENT_WITNESS_ROTATION_CUSTODY",
            "witness_slots":0,"independent_witnesses_verified":0,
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
    need(all(supplied) or not any(supplied),"partial witness rotation inputs")
    if all(supplied):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        output=report(append(read(args.previous),read(args.source_history),
                             read(args.signed_source),read(args.claims)))
    else:output=missing()
    dest=Path(args.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as stream:
        json.dump(output,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps({"phase":output["phase"],"status":output["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-157 HOLD: no independently verified witness ancestry")
if __name__=="__main__":main()
