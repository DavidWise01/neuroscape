#!/usr/bin/env python3
"""RUST-151 — out-of-band root enrollment, key rotation and revocation.

A three-witness, append-only local custody ledger. Claimed enrollment proofs,
rotations and revocations NEVER authenticate themselves. Missing independent
out-of-band key pins and challenge witnesses permanently preserve HOLD.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need
from trusted_attestation_intake_rust150 import validate as validate150, report as report150

DOMAIN="NEUROSCAPE_RUST151_OUT_OF_BAND_KEY_CUSTODY_V1"
HOLD="HOLD_OUT_OF_BAND_TRUST_ROOT_UNVERIFIED"
ZERO="0"*64
CAP=1024
ROOTS=("controller","signer","root","network","acquisition")
EVENTS=("ENROLL","ROTATE","REVOKE")
REQUEST_FIELDS={"witness_id","attestation_sha256","root_id","key_pin",
                "predecessor_key_pin","event","challenge_nonce_sha256",
                "custody_transcript_sha256","source_ancestry",
                "origin","out_of_band_pin_verified","key_ownership_verified",
                "independent_witness_verified","release_authorized"}

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(ch in "0123456789abcdef" for ch in value),
         "lowercase SHA-256 required")
    return value

def ident(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "bounded identifier required")
    return value

def request(attestation,index,event="ENROLL",predecessor=None):
    need(event in EVENTS,"unknown custody event")
    return {"witness_id":attestation["witness_id"],
            "attestation_sha256":attestation["attestation_sha256"],
            "root_id":"claimant-root-"+str(index),
            "key_pin":digest({"witness":index,"event":event}),
            "predecessor_key_pin":predecessor,
            "event":event,
            "challenge_nonce_sha256":digest({"challenge":index,"event":event}),
            "custody_transcript_sha256":digest({
                "attestation":attestation["attestation_sha256"],
                "event":event,"index":index}),
            "source_ancestry":dict(attestation["source_ancestry"]),
            "origin":"CLAIMANT_SUPPLIED",
            "out_of_band_pin_verified":False,
            "key_ownership_verified":False,
            "independent_witness_verified":False,
            "release_authorized":False}

def check_shape(item):
    need(isinstance(item,dict) and set(item)==REQUEST_FIELDS,
         "key custody event schema invalid")
    ident(item["witness_id"]);ident(item["root_id"])
    for key in ("attestation_sha256","key_pin","challenge_nonce_sha256",
                "custody_transcript_sha256"):sha(item[key])
    if item["predecessor_key_pin"] is not None:
        sha(item["predecessor_key_pin"])
    need(item["event"] in EVENTS,"unsupported key custody operation")
    need(item["origin"]=="CLAIMANT_SUPPLIED"
         and item["out_of_band_pin_verified"] is False
         and item["key_ownership_verified"] is False
         and item["independent_witness_verified"] is False
         and item["release_authorized"] is False,
         "unverified out-of-band custody asserted as authority")
    ancestry=item["source_ancestry"]
    need(isinstance(ancestry,dict) and set(ancestry)==set(ROOTS),
         "five-dimensional ancestry required")
    for value in ancestry.values():sha(value)

def state(history):
    current={}
    for row in history:
        for event in row["observation"]["events"]:
            current[event["witness_id"]]=(event["root_id"],event["key_pin"],
                                           event["event"])
    return current

def check_transition(before,item):
    prior=before.get(item["witness_id"])
    if item["event"]=="ENROLL":
        need(prior is None,"duplicate root enrollment cannot overwrite ancestry")
        need(item["predecessor_key_pin"] is None,
             "initial enrollment must not inherit a hidden key")
    else:
        need(prior is not None and prior[2]!="REVOKE",
             "cannot rotate/revoke an absent or revoked root")
        need(item["predecessor_key_pin"]==prior[1],
             "custody key predecessor does not match previous pin")
        need(item["root_id"]==prior[0],
             "root identity reclassified across key succession")
        if item["event"]=="ROTATE":
            need(item["key_pin"]!=prior[1],
                 "rotation must use a new key pin")
        else:
            need(item["key_pin"]==prior[1],
                 "revocation must identify the revoked key")
    return {**before,item["witness_id"]:(item["root_id"],item["key_pin"],
                                         item["event"])}

def inspect_history(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only custody ledger required")
    head=ZERO
    previous={}
    seen_nonces=set()
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "key custody history row schema invalid")
        payload={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(payload),
             "key custody SHA-256 predecessor or digest rewritten")
        obs=row["observation"]
        need(isinstance(obs,dict) and set(obs)=={
             "source_head_sha256","source_history_sha256",
             "events","source_conflicts_sha256"},
             "enrollment observation schema invalid")
        for key in ("source_head_sha256","source_history_sha256",
                    "source_conflicts_sha256"):sha(obs[key])
        events=obs["events"]
        need(isinstance(events,list) and len(events)==3,
             "three-witness key custody epoch required")
        local=dict(previous)
        nonces=set()
        for event in events:
            check_shape(event)
            nonce=event["challenge_nonce_sha256"]
            need(nonce not in nonces and nonce not in seen_nonces,
                 "replayed custody challenge nonce")
            nonces.add(nonce)
            local=check_transition(local,event)
        flags=conflicts(history[:index],obs)
        need(row["retained_conflicts"]==flags,
             "historical custody conflict was erased")
        need(row["authority_hold"] is True,"authority HOLD altered")
        previous=local
        seen_nonces.update(nonces)
        head=row["entry_sha256"]
    return head

def conflicts(history,obs):
    flags={"TRUST_ROOT_OUT_OF_BAND_UNVERIFIED",
           "KEY_OWNERSHIP_INDEPENDENCE_UNVERIFIED"}
    all_events=[e for row in history for e in row["observation"]["events"]]
    for i,item in enumerate(obs["events"]):
        for other in obs["events"][i+1:]+all_events:
            for key,label in (
                ("key_pin","REUSED_CUSTODY_KEY_PIN"),
                ("custody_transcript_sha256","REPLAYED_CUSTODY_TRANSCRIPT"),
                ("attestation_sha256","REUSED_ATTESTATION"),
                ("root_id","REUSED_ROOT_ID"),
                ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE")):
                if item[key]==other[key]:flags.add(label)
            for dimension in ROOTS:
                if item["source_ancestry"][dimension]==other["source_ancestry"][dimension]:
                    flags.add("SHARED_"+dimension.upper()+"_ANCESTRY")
    for row in history:
        old=row["observation"]
        if old["source_head_sha256"]==obs["source_head_sha256"]:
            flags.add("REUSED_EXTERNAL_ATTESTATION_SOURCE")
    return sorted(flags)

def validate(history):
    return inspect_history(history)

def append(history,source,events):
    head=validate(history)
    need(len(history)<CAP,"custody history capacity exhausted")
    validate150(source)
    need(bool(source),"missing RUST-150 trust intake source")
    source_report=report150(source)
    need(source_report["status"]=="HOLD_EXTERNAL_TRUST_ROOT_UNVERIFIED"
         and source_report["independently_trusted_attestations"]==0,
         "unverified trust source must remain HOLD")
    attestations=source[-1]["observation"]["attestations"]
    need(isinstance(events,list) and len(events)==3,
         "exactly three custody events required")
    before=state(history)
    nonces={e["challenge_nonce_sha256"]
            for row in history for e in row["observation"]["events"]}
    local=dict(before)
    new_nonces=set()
    for attestation,event in zip(attestations,events):
        check_shape(event)
        need(event["witness_id"]==attestation["witness_id"]
             and event["attestation_sha256"]==attestation["attestation_sha256"]
             and event["source_ancestry"]==attestation["source_ancestry"],
             "event not bound to source attestation ancestry")
        nonce=event["challenge_nonce_sha256"]
        need(nonce not in nonces and nonce not in new_nonces,
             "duplicate/replayed custody nonce")
        new_nonces.add(nonce)
        local=check_transition(local,event)
    obs={"source_head_sha256":source_report["head_sha256"],
         "source_history_sha256":source_report["history_sha256"],
         "source_conflicts_sha256":digest(source[-1]["retained_conflicts"]),
         "events":[dict(e) for e in events]}
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"empty key custody history cannot be signed")
    return {"phase":"RUST-151","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "conflicts_sha256":digest([
                {"index":row["index"],"flags":row["retained_conflicts"]}
                for row in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_trust_roots_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed key custody checkpoint required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed key custody history rewritten")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def report(history):
    head=validate(history)
    need(bool(history),"empty custody history cannot qualify")
    current=state(history)
    return {"phase":"RUST-151","domain":DOMAIN,"status":HOLD,
            "head_sha256":head,"history_sha256":digest(history),
            "claimed_trust_roots":3,
            "revoked_root_records":sum(t[2]=="REVOKE" for t in current.values()),
            "independent_trust_roots_verified":0,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-151","status":"HOLD_MISSING_OUT_OF_BAND_ROOT_ENROLLMENT",
            "claimed_trust_roots":0,"independent_trust_roots_verified":0,
            "independently_authenticated_witnesses":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for key in ("previous","source-history","events"):
        parser.add_argument("--"+key)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    args_in=(args.previous,args.source_history,args.events)
    need(all(args_in) or not any(args_in),"partial root-custody evidence inputs")
    if all(args_in):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=report(append(load(args.previous),load(args.source_history),
                             load(args.events)))
    else:result=missing()
    dest=Path(args.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as file:
        json.dump(result,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-151 HOLD: independently pinned roots unavailable")
if __name__=="__main__":main()
