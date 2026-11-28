#!/usr/bin/env python3
"""RUST-125: bounded immutable cross-epoch signed-fork custody ledger.

Input is a locally validated RUST-124 report, not proof of independent custody.
All histories and conflicts remain observation-only; authority stays HOLD.
"""
import argparse
import hashlib
import json
from pathlib import Path
from century_source_freeze_rust100 import canonical
from rotation_rust022 import verify_key_and_signature
from operator_continuity_rust105 import need

DOMAIN="NEUROSCAPE_RUST125_DURABLE_SIGNED_FORK_AUDIT_V1"
SOURCE="NEUROSCAPE_RUST124_SIGNED_FORK_CUSTODY_AUDIT_V1"
SOURCE_HOLD="HOLD_SIGNED_FORK_CUSTODY_INDEPENDENCE_UNVERIFIED"
HOLD="HOLD_DURABLE_SIGNED_FORK_CUSTODY_UNVERIFIED"
ZERO="0"*64
CAP=1024
COPY_KEYS=("custodian_id","retrieval_id","acquisition_nonce_sha256",
           "epoch_count","head_sha256","history_sha256","all_forks_sha256",
           "payload_sha256","signature_receipt_sha256","signer_pin",
           "signed_nonce_sha256")
AUTHORITY=("external_channels_authenticated","independent_external_custody_verified",
           "globally_authenticated_latest","fork_selected","release_authorized",
           "recovery_authorized","live_gameplay_authorized")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64
         and all(c in "0123456789abcdef" for c in value),"invalid SHA-256")
    return value

def check_copy(copy):
    need(isinstance(copy,dict) and set(copy)==set(COPY_KEYS),
         "unexpected signed fork custody copy schema")
    for field in ("custodian_id","retrieval_id"):
        need(isinstance(copy[field],str) and 0<len(copy[field])<=128,
             "invalid custodian identity")
    need(type(copy["epoch_count"]) is int and 0<copy["epoch_count"]<=CAP,
         "invalid signed epoch")
    for key in COPY_KEYS:
        if key not in ("custodian_id","retrieval_id","epoch_count"):sha(copy[key])

def validate_observation(obs):
    need(isinstance(obs,dict) and set(obs)=={
        "report_sha256","previous_head_sha256","current_head_sha256",
        "claims","ancestry_sha256","prior_conflicts"},
        "fork audit observation schema mismatch")
    sha(obs["report_sha256"])
    old=sha(obs["previous_head_sha256"])
    now=sha(obs["current_head_sha256"])
    need(old!=now,"nonadvancing highwater heads")
    claims=obs["claims"];pins=obs["ancestry_sha256"]
    need(isinstance(claims,list) and len(claims)==2
         and isinstance(pins,list) and len(pins)==2,
         "exactly two signed highwaters and ancestry pins required")
    for claim in claims:check_copy(claim)
    for pin in pins:sha(pin)
    need(claims[0]["head_sha256"]==old
         and claims[1]["head_sha256"]==now
         and claims[0]["epoch_count"]<claims[1]["epoch_count"],
         "previous/current copies do not match ancestry")
    conflicts=obs["prior_conflicts"]
    need(isinstance(conflicts,list) and conflicts==sorted(set(conflicts))
         and all(isinstance(x,str) and 0<len(x)<128 for x in conflicts),
         "invalid source conflict history")
    need("STALE_PREDECESSOR_HIGHWATER" in conflicts
         and "COMPETING_SIGNED_FORK_HEADS" in conflicts,
         "stale predecessor or signed fork evidence missing")

def observe(report):
    need(isinstance(report,dict) and report.get("phase")=="RUST-124"
         and report.get("domain")==SOURCE and report.get("status")==SOURCE_HOLD
         and report.get("local_signature_and_byte_parity_verified") is True,
         "RUST-124 signed fork HOLD observation required")
    for key in AUTHORITY:
        need(report.get(key) is False,"upstream grants prohibited authority")
    obs={"report_sha256":digest(report),
         "previous_head_sha256":report.get("previous_head_sha256"),
         "current_head_sha256":report.get("current_head_sha256"),
         "claims":report.get("retained_claims"),
         "ancestry_sha256":report.get("ancestry_sha256"),
         "prior_conflicts":report.get("retained_conflicts")}
    validate_observation(obs)
    return obs

def conflicts(history,observation):
    reasons=set(observation["prior_conflicts"])
    for row in history:
        old=row["observation"]
        if old["report_sha256"]==observation["report_sha256"]:
            reasons.add("REPLAYED_SIGNED_FORK_AUDIT")
        if observation["current_head_sha256"]==old["previous_head_sha256"]:
            reasons.add("REINTRODUCED_STALE_SIGNED_FORK_HEAD")
        if observation["current_head_sha256"]!=old["current_head_sha256"]:
            reasons.add("UNPROVEN_CROSS_EPOCH_SIGNED_FORK_ORDER")
        if set(observation["ancestry_sha256"]) & set(old["ancestry_sha256"]):
            reasons.add("REUSED_CUSTODY_ANCESTRY")
        for prior in old["claims"]:
            for new in observation["claims"]:
                for key,label in (
                    ("custodian_id","REUSED_CUSTODIAN_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("payload_sha256","REINTRODUCED_SIGNED_FORK_BYTES"),
                    ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
                    ("signer_pin","REUSED_SIGNER_PIN"),
                    ("signed_nonce_sha256","REPLAYED_SIGNED_NONCE")):
                    if prior[key]==new[key]:reasons.add(label)
                if new["epoch_count"]<prior["epoch_count"]:
                    reasons.add("STALE_SIGNED_FORK_EPOCH")
                if (new["epoch_count"]==prior["epoch_count"]
                    and new["head_sha256"]!=prior["head_sha256"]):
                    reasons.add("COMPETING_SIGNED_HEAD_SAME_EPOCH")
    return sorted(reasons)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "invalid bounded fork custody history")
    head=ZERO
    for i,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "signed fork ledger row shape invalid")
        core={key:value for key,value in row.items() if key!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==i and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(core),
             "append-only custody history altered")
        validate_observation(row["observation"])
        need(row["retained_conflicts"]==conflicts(history[:i],row["observation"]),
             "cross-epoch conflicts erased")
        need(row["authority_hold"] is True,"unauthorized fork promotion")
        head=row["entry_sha256"]
    return head

def append(history,report):
    head=validate(history)
    need(len(history)<CAP,"capacity reached: immutable history cannot be overwritten")
    obs=observe(report)
    core={"domain":DOMAIN,"index":len(history),"previous_sha256":head,
          "observation":obs,"retained_conflicts":conflicts(history,obs),
          "authority_hold":True}
    result=history+[{**core,"entry_sha256":digest(core)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"nonempty signed custody history required")
    return {"phase":"RUST-125","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "all_conflicts_sha256":digest([
                {"index":r["index"],"conflicts":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed custody highwater required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed fork highwater content altered")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,old_signed,new_signed,verifier=verify_key_and_signature):
    prior=validate(previous)
    latest=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "rollback or signed fork ancestry rewrite")
    first,receipt_a=verify_signed(previous,old_signed,verifier)
    last,receipt_b=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==prior,
         "broken predecessor digest")
    need(first["signer_pin"]!=last["signer_pin"]
         and first["nonce_sha256"]!=last["nonce_sha256"],
         "replayed signing identity or nonce")
    return {"phase":"RUST-125","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":prior,"current_head_sha256":latest,
            "previous_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "history_sha256":last["history_sha256"],
            "all_conflicts_sha256":last["all_conflicts_sha256"],
            "fork_history_retained":True,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-125",
            "status":"HOLD_MISSING_SIGNED_FORK_CUSTODY_CONTINUITY",
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False,
            "live_gameplay_authorized":False}

def main():
    parser=argparse.ArgumentParser()
    for name in ("previous","current","old-signed","new-signed"):
        parser.add_argument("--"+name)
    parser.add_argument("--output",required=True)
    parser.add_argument("--allow-hold-record",action="store_true")
    a=parser.parse_args()
    sources=(a.previous,a.current,a.old_signed,a.new_signed)
    need(all(sources) or not any(sources),"partial signed fork history bundle")
    if all(sources):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(load(a.previous),load(a.current),
                     load(a.old_signed),load(a.new_signed))
    else:result=missing()
    path=Path(a.output);path.parent.mkdir(parents=True,exist_ok=True)
    with path.open("x",encoding="utf-8") as f:
        json.dump(result,f,sort_keys=True,indent=2);f.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not a.allow_hold_record:
        raise SystemExit("RUST-125 HOLD: independently verified custody absent")

if __name__=="__main__":
    main()
