#!/usr/bin/env python3
"""RUST-142 append-only signed custody continuity of RUST-141 highwater claims.

All witness material is CLAIMANT_SUPPLIED. Local signature verification and
five-dimensional ancestry correlation cannot qualify independent external
custody, elect a fork, or authorize recovery/release.
"""
import argparse
import hashlib
import json
from pathlib import Path
from rotation_rust022 import canonical, verify_key_and_signature
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST142_EXTERNAL_HIGHWATER_CUSTODY_V1"
SOURCE="NEUROSCAPE_RUST141_PROVIDER_HIGHWATER_QUALIFICATION_V1"
SOURCE_HOLD="HOLD_EXTERNAL_PROVIDER_HIGHWATER_UNVERIFIED"
HOLD="HOLD_EXTERNAL_HIGHWATER_CUSTODY_UNVERIFIED"
ZERO="0"*64
CAP=1024
CLAIM=("custodian_id","retrieval_id","acquisition_nonce_sha256",
       "challenge_nonce_sha256","head_sha256","history_sha256",
       "retained_conflicts_sha256","epoch_count","payload_sha256",
       "signer_pin","signed_nonce_sha256","signature_receipt_sha256")
AUTHORITY=("external_channels_authenticated","independent_external_custody_verified",
           "globally_authenticated_latest","fork_selected",
           "recovery_authorized","release_authorized","live_gameplay_authorized")
MANDATORY=("STALE_PREDECESSOR_HIGHWATER",
           "COMMON_SIGNED_PROVIDER_FORK_ANCESTRY",
           "EXTERNAL_ACQUISITION_UNVERIFIED")

def digest(obj):
    return hashlib.sha256(canonical(obj)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(c in "0123456789abcdef" for c in value),
         "lowercase SHA-256 required")
    return value

def claim_shape(value):
    need(isinstance(value,dict) and set(value)==set(CLAIM),
         "highwater claim projection schema invalid")
    for name in ("custodian_id","retrieval_id"):
        need(isinstance(value[name],str) and 0<len(value[name])<=128,
             "bounded custodian or retrieval identity required")
    need(type(value["epoch_count"]) is int and 0<value["epoch_count"]<=CAP,
         "invalid highwater epoch")
    for name in CLAIM:
        if name not in ("custodian_id","retrieval_id","epoch_count"):
            sha(value[name])

def observation_shape(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "report_sha256","previous_head_sha256","current_head_sha256",
         "claims","ancestry_sha256","upstream_conflicts"},
         "custody observation shape invalid")
    sha(obs["report_sha256"])
    old=sha(obs["previous_head_sha256"])
    new=sha(obs["current_head_sha256"])
    need(old!=new,"nonadvancing signed provider highwater")
    claims=obs["claims"]
    ancestry=obs["ancestry_sha256"]
    need(isinstance(claims,list) and len(claims)==3
         and isinstance(ancestry,list) and len(ancestry)==3,
         "exactly three source highwater projections required")
    for claim in claims:claim_shape(claim)
    for pin in ancestry:sha(pin)
    need(claims[0]["head_sha256"]==old
         and claims[1]["head_sha256"]==new
         and claims[2]["head_sha256"]==new
         and claims[0]["epoch_count"]<claims[1]["epoch_count"]
         and claims[1]["epoch_count"]==claims[2]["epoch_count"],
         "stale/current highwater ancestry misordered")
    flags=obs["upstream_conflicts"]
    need(isinstance(flags,list) and flags==sorted(set(flags))
         and all(isinstance(x,str) and 0<len(x)<128 for x in flags)
         and all(x in flags for x in MANDATORY),
         "source highwater conflict exclusions erased")

def observe(report):
    need(isinstance(report,dict) and report.get("phase")=="RUST-141"
         and report.get("domain")==SOURCE
         and report.get("status")==SOURCE_HOLD
         and report.get("locally_verified_checkpoint_byte_parity") is True
         and report.get("locally_verified_conflict_commitments") is True
         and report.get("claimed_external_highwaters")==3
         and report.get("independent_external_highwaters_verified")==0,
         "RUST-141 claimant-supplied HOLD report required")
    for field in AUTHORITY:
        need(report.get(field) is False,
             "locally valid provider copy cannot assert independent authority")
    obs={"report_sha256":digest(report),
         "previous_head_sha256":report.get("previous_head_sha256"),
         "current_head_sha256":report.get("current_head_sha256"),
         "claims":report.get("retained_claims"),
         "ancestry_sha256":report.get("ancestry_sha256"),
         "upstream_conflicts":report.get("retained_conflicts")}
    observation_shape(obs)
    return obs

def conflicts(previous,obs):
    found=set(obs["upstream_conflicts"])
    for row in previous:
        past=row["observation"]
        if past["report_sha256"]==obs["report_sha256"]:
            found.add("REPLAYED_HIGHWATER_AUDIT")
        if obs["current_head_sha256"]==past["previous_head_sha256"]:
            found.add("REINTRODUCED_STALE_HIGHWATER")
        if obs["current_head_sha256"]!=past["current_head_sha256"]:
            found.add("UNPROVEN_CROSS_EPOCH_FORK_ORDER")
        if set(obs["ancestry_sha256"]) & set(past["ancestry_sha256"]):
            found.add("REUSED_CUSTODY_ANCESTRY")
        for a in obs["claims"]:
            for b in past["claims"]:
                for key,flag in (
                    ("custodian_id","REUSED_CUSTODIAN_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("challenge_nonce_sha256","REPLAYED_CHALLENGE_NONCE"),
                    ("head_sha256","REINTRODUCED_SIGNED_HEAD"),
                    ("payload_sha256","REPLAYED_SIGNED_HIGHWATER_BYTES"),
                    ("signature_receipt_sha256","REPLAYED_SIGNATURE_RECEIPT"),
                    ("signer_pin","REUSED_SIGNER_PIN"),
                    ("signed_nonce_sha256","REPLAYED_SIGNING_NONCE")):
                    if a[key]==b[key]:found.add(flag)
                if a["epoch_count"]<b["epoch_count"]:
                    found.add("REINTRODUCED_STALE_EPOCH")
                if a["epoch_count"]==b["epoch_count"] and a["head_sha256"]!=b["head_sha256"]:
                    found.add("CONFLICTING_HEAD_SAME_EPOCH")
    return sorted(found)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded append-only highwater custody required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
             "domain","index","previous_sha256","observation",
             "retained_conflicts","authority_hold","entry_sha256"},
             "custody history row shape invalid")
        body={k:v for k,v in row.items() if k!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "immutable custody predecessor or digest rewritten")
        observation_shape(row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:index],row["observation"]),
             "historical custody conflicts erased")
        need(row["authority_hold"] is True,"custody HOLD altered")
        head=row["entry_sha256"]
    return head

def append(history,report):
    head=validate(history)
    need(len(history)<CAP,"custody capacity reached without overwrite")
    obs=observe(report)
    body={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"cannot sign empty custody history")
    return {"phase":"RUST-142","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "retained_conflicts_sha256":digest([
                {"index":r["index"],"flags":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed external highwater custody required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"custody checkpoint rewritten")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,old_signed,new_signed,verifier=verify_key_and_signature):
    old=validate(previous);new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "custody rollback or modified immutable prefix")
    a,receipt_a=verify_signed(previous,old_signed,verifier)
    b,receipt_b=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "custody signed history discontinuity")
    need(a["signer_pin"]!=b["signer_pin"]
         and a["nonce_sha256"]!=b["nonce_sha256"],
         "signer identity or nonce replayed")
    return {"phase":"RUST-142","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "previous_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "history_sha256":b["history_sha256"],
            "retained_conflicts_sha256":b["retained_conflicts_sha256"],
            "historical_conflicts_preserved":True,
            "independent_external_highwaters_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-142",
            "status":"HOLD_MISSING_EXTERNAL_HIGHWATER_CUSTODY_CONTINUITY",
            "independent_external_highwaters_verified":0,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "recovery_authorized":False,"release_authorized":False,
            "live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for item in ("previous","current","old-signed","new-signed"):
        parser.add_argument("--"+item)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    args=parser.parse_args()
    inputs=(args.previous,args.current,args.old_signed,args.new_signed)
    need(all(inputs) or not any(inputs),"partial signed highwater evidence")
    if all(inputs):
        read=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(read(args.previous),read(args.current),
                     read(args.old_signed),read(args.new_signed))
    else:result=missing()
    dest=Path(args.output);dest.parent.mkdir(parents=True,exist_ok=True)
    with dest.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-142 HOLD: independently acquired highwaters unverified")

if __name__=="__main__":main()
