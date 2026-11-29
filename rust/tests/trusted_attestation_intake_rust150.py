#!/usr/bin/env python3
"""RUST-150: bounded trusted external attestation intake.

Trust roots must be pinned out-of-band by an independent custodian. This
module checks the shape, challenge binding, signer continuity, and replay of
supplied transcripts but deliberately DOES NOT claim independent trust or
release authority; a supplied pin/signature is not independent provenance.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from rejection_reconsideration_rust149 import validate as validate149, report as report149
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST150_TRUSTED_ATTESTATION_INTAKE_V1"
HOLD="HOLD_EXTERNAL_TRUST_ROOT_UNVERIFIED"
ZERO="0"*64
CAP=1024
DIMENSIONS=("controller","signer","root","network","acquisition")
ATTEST_KEYS={"witness_id","review_evidence_sha256","source_head_sha256",
             "challenge_nonce_sha256","transcript_sha256","signer_pin",
             "provider_key_id","trust_root_origin","source_ancestry",
             "external_signature_verified","trust_root_independently_pinned",
             "custody_independent","release_authorized"}

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),
         "lowercase sha256 required")
    return value

def ident(value):
    need(isinstance(value,str) and 0<len(value)<=128,
         "bounded identity required")
    return value

def proposed_attestation(review,index):
    return {"witness_id":review["witness_id"],
            "review_evidence_sha256":review["review_evidence_sha256"],
            "source_head_sha256":review["rejected_source_head_sha256"],
            "challenge_nonce_sha256":review["review_nonce_sha256"],
            "transcript_sha256":digest({"review":review["review_evidence_sha256"],
                                        "session":index}),
            "signer_pin":digest({"signer":index}),
            "provider_key_id":"claimed-provider-"+str(index),
            "trust_root_origin":"CLAIMANT_SUPPLIED",
            "source_ancestry":dict(review["source_ancestry"]),
            "external_signature_verified":False,
            "trust_root_independently_pinned":False,
            "custody_independent":False,
            "release_authorized":False}

def inspect(review,item):
    need(isinstance(item,dict) and set(item)==ATTEST_KEYS,
         "attestation intake schema mismatch")
    ident(item["witness_id"]);ident(item["provider_key_id"])
    for key in ("review_evidence_sha256","source_head_sha256",
                "challenge_nonce_sha256","transcript_sha256","signer_pin"):
        sha(item[key])
    need(item["trust_root_origin"]=="CLAIMANT_SUPPLIED",
         "unverified trust root origin")
    for key in ("external_signature_verified","trust_root_independently_pinned",
                "custody_independent","release_authorized"):
        need(item[key] is False,"external trust authority forged")
    for key,prior in (("witness_id","witness_id"),
                      ("review_evidence_sha256","review_evidence_sha256"),
                      ("source_head_sha256","rejected_source_head_sha256"),
                      ("challenge_nonce_sha256","review_nonce_sha256")):
        need(item[key]==review[prior],"attestation not bound to refused review")
    ancestry=item["source_ancestry"]
    need(isinstance(ancestry,dict) and set(ancestry)==set(DIMENSIONS)
         and ancestry==review["source_ancestry"],
         "independent source ancestry not established")
    for val in ancestry.values():sha(val)
    return {**item,"attestation_sha256":digest(item),
            "qualification":"HOLD_UNPINNED_EXTERNAL_TRUST_ROOT",
            "review_reversal_allowed":False}

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_head_sha256","source_history_sha256",
         "source_conflicts_sha256","attestations"},
         "attestation observation schema invalid")
    for name in ("source_head_sha256","source_history_sha256",
                 "source_conflicts_sha256"):sha(obs[name])
    rows=obs["attestations"]
    need(isinstance(rows,list) and len(rows)==3,
         "three independent attestation slots required")
    for row in rows:
        need(isinstance(row,dict) and set(row)==
             ATTEST_KEYS|{"attestation_sha256","qualification",
                          "review_reversal_allowed"},
             "attestation projection schema invalid")
        original={k:v for k,v in row.items() if k in ATTEST_KEYS}
        need(row["attestation_sha256"]==digest(original)
             and row["qualification"]=="HOLD_UNPINNED_EXTERNAL_TRUST_ROOT"
             and row["review_reversal_allowed"] is False,
             "attestation projection promoted or rewritten")
        need(row["trust_root_origin"]=="CLAIMANT_SUPPLIED"
             and row["external_signature_verified"] is False
             and row["trust_root_independently_pinned"] is False
             and row["custody_independent"] is False
             and row["release_authorized"] is False,
             "retained external trust authority forged")
        ancestry=row["source_ancestry"]
        need(isinstance(ancestry,dict) and set(ancestry)==set(DIMENSIONS),
             "ancestry erased")
        for value in ancestry.values():sha(value)

def observe(source,claims):
    validate149(source)
    need(bool(source),"RUST-149 reconsideration source missing")
    prior=report149(source)
    need(prior["status"]=="HOLD_RECONSIDERATION_EXTERNAL_INDEPENDENCE_UNVERIFIED"
         and prior["independently_admitted_witnesses"]==0,
         "source witness admission is not HOLD")
    reviews=source[-1]["observation"]["reviews"]
    need(isinstance(claims,list) and len(claims)==3,
         "exactly three claimant attestation records required")
    return {"source_head_sha256":prior["head_sha256"],
            "source_history_sha256":prior["history_sha256"],
            "source_conflicts_sha256":prior["conflicts_sha256"],
            "attestations":[inspect(r,c) for r,c in zip(reviews,claims)]}

def conflicts(history,obs):
    flags={"CLAIMANT_ROOT_NOT_INDEPENDENTLY_PINNED",
           "INDEPENDENT_ATTESTATION_NOT_VERIFIED"}
    old=[a for e in history for a in e["observation"]["attestations"]]
    for i,a in enumerate(obs["attestations"]):
        for b in obs["attestations"][i+1:]+old:
            for field,label in (("witness_id","REUSED_WITNESS"),
                ("review_evidence_sha256","REPLAYED_REVIEW_EVIDENCE"),
                ("transcript_sha256","REPLAYED_TRANSCRIPT"),
                ("signer_pin","REUSED_CLAIMED_SIGNER"),
                ("provider_key_id","REUSED_PROVIDER_KEY"),
                ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                ("attestation_sha256","REPLAYED_ATTESTATION")):
                if a[field]==b[field]:flags.add(label)
            for dim in DIMENSIONS:
                if a["source_ancestry"][dim]==b["source_ancestry"][dim]:
                    flags.add("SHARED_"+dim.upper()+"_ANCESTRY")
    for entry in history:
        if entry["observation"]["source_head_sha256"]==obs["source_head_sha256"]:
            flags.add("REUSED_RECONSIDERATION_HISTORY")
    return sorted(flags)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only trust history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "trust ledger schema invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "attestation history tampered")
        observation_shape(row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:index],row["observation"]),
             "trust replay/conflicts erased")
        need(row["authority_hold"] is True,"independent custody illegally promoted")
        head=row["entry_sha256"]
    return head

def append(history,source,claims):
    head=validate(history)
    need(len(history)<CAP,"capacity reached; no overwrite")
    obs=observe(source,claims)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"empty attestation history cannot be signed")
    return {"phase":"RUST-150","domain":DOMAIN,
            "epoch_count":len(history),"head_sha256":head,
            "history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":r["index"],"conflicts":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"release_authorized":False,
            "recovery_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed trust checkpoint required")
    payload=checkpoint(history,sha(signed.get("signer_pin")),
                       sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==payload,"signed trust checkpoint mismatch")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     payload["signer_pin"],canonical(payload))
    return payload,sha(receipt)

def report(history):
    head=validate(history)
    need(bool(history),"missing external trust evidence")
    return {"phase":"RUST-150","domain":DOMAIN,"status":HOLD,
            "history_sha256":digest(history),"head_sha256":head,
            "claimed_attestations":3,
            "independently_trusted_attestations":0,
            "independently_authenticated_witnesses":0,
            "old_rejections_unchanged":True,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-150",
            "status":"HOLD_MISSING_INDEPENDENT_TRUST_ROOT",
            "claimed_attestations":0,"independently_trusted_attestations":0,
            "independently_authenticated_witnesses":0,
            "old_rejections_unchanged":True,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for key in ("previous","source-history","claims"):parser.add_argument("--"+key)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    fields=(args.previous,args.source_history,args.claims)
    need(all(fields) or not any(fields),"partial external attestation evidence")
    if all(fields):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=report(append(read(args.previous),read(args.source_history),
                             read(args.claims)))
    else:result=missing()
    path=Path(args.output);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8") as file:
        json.dump(result,file,sort_keys=True,indent=2);file.write("\n")
    print(json.dumps({"phase":result["phase"],"status":result["status"]},sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-150 HOLD: independent trust roots unverified")

if __name__=="__main__":main()
