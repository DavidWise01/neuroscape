#!/usr/bin/env python3
"""RUST-129: durable external fork-audit custody continuity.

Observational-only append-only evidence. RUST-128 claims remain custody-HOLD;
local signature parity never establishes independent acquisition or authority.
"""
import argparse
import hashlib
import json
from pathlib import Path
from century_source_freeze_rust100 import canonical
from operator_continuity_rust105 import need
from rotation_rust022 import verify_key_and_signature

DOMAIN="NEUROSCAPE_RUST129_PERSISTENT_SIGNED_FORK_AUDIT_V1"
SOURCE="NEUROSCAPE_RUST128_SIGNED_FORK_CONTINUITY_AUDIT_V1"
SOURCE_HOLD="HOLD_SIGNED_FORK_CONTINUITY_EXTERNAL_CUSTODY_UNVERIFIED"
HOLD="HOLD_PERSISTENT_SIGNED_FORK_AUDIT_CUSTODY_UNVERIFIED"
ZERO="0"*64
CAP=1024
COPY_KEYS=("custodian_id","retrieval_id","acquisition_nonce_sha256",
           "epoch_count","head_sha256","history_sha256",
           "conflicts_sha256","payload_sha256",
           "signature_receipt_sha256","signer_pin","signed_nonce_sha256")
AUTHORITY=("independent_external_custody_verified","external_channels_authenticated",
           "globally_authenticated_latest","fork_selected","recovery_authorized",
           "release_authorized","live_gameplay_authorized")
FORK_MARKERS=("STALE_PREDECESSOR_HIGHWATER","DIFFERENT_SIGNED_FORK_CONTINUITY_HEADS")

def digest(value):
    return hashlib.sha256(canonical(value)).hexdigest()

def sha(value):
    need(isinstance(value,str) and len(value)==64 and
         all(ch in "0123456789abcdef" for ch in value),
         "lowercase SHA-256 required")
    return value

def validate_copy(item):
    need(isinstance(item,dict) and set(item)==set(COPY_KEYS),
         "external audit copy shape invalid")
    for field in ("custodian_id","retrieval_id"):
        need(isinstance(item[field],str) and 0<len(item[field])<=128,
             "custodian/retrieval identity invalid")
    need(type(item["epoch_count"]) is int and 0<item["epoch_count"]<=CAP,
         "external epoch count invalid")
    for field in COPY_KEYS:
        if field not in ("custodian_id","retrieval_id","epoch_count"):
            sha(item[field])

def validate_observation(obs):
    need(isinstance(obs,dict) and set(obs)=={
         "source_report_sha256","previous_head_sha256","current_head_sha256",
         "claims","ancestry_sha256","upstream_conflicts"},
         "external audit observation schema invalid")
    sha(obs["source_report_sha256"])
    previous=sha(obs["previous_head_sha256"])
    current=sha(obs["current_head_sha256"])
    need(previous!=current,"nonadvancing external audit observation")
    claims=obs["claims"];ancestry=obs["ancestry_sha256"]
    need(isinstance(claims,list) and len(claims)==2 and
         isinstance(ancestry,list) and len(ancestry)==2,
         "two signed claims and custody ancestry required")
    for claim in claims:validate_copy(claim)
    for pin in ancestry:sha(pin)
    need(claims[0]["head_sha256"]==previous
         and claims[1]["head_sha256"]==current
         and claims[0]["epoch_count"]<claims[1]["epoch_count"],
         "signed claims not bound to predecessor/successor")
    flags=obs["upstream_conflicts"]
    need(isinstance(flags,list) and flags==sorted(set(flags))
         and all(isinstance(x,str) and 0<len(x)<128 for x in flags)
         and all(x in flags for x in FORK_MARKERS),
         "stale and divergent upstream fork evidence required")

def observe(report):
    need(isinstance(report,dict) and report.get("phase")=="RUST-128"
         and report.get("domain")==SOURCE
         and report.get("status")==SOURCE_HOLD
         and report.get("locally_verified_signed_byte_parity") is True,
         "locally validated RUST-128 HOLD audit required")
    for key in AUTHORITY:
        need(report.get(key) is False,"unearned custody or fork authority")
    obs={"source_report_sha256":digest(report),
         "previous_head_sha256":report.get("previous_head_sha256"),
         "current_head_sha256":report.get("current_head_sha256"),
         "claims":report.get("retained_claims"),
         "ancestry_sha256":report.get("ancestry_sha256"),
         "upstream_conflicts":report.get("retained_conflicts")}
    validate_observation(obs)
    return obs

def correlations(history,obs):
    reasons=set(obs["upstream_conflicts"])
    for entry in history:
        old=entry["observation"]
        if old["source_report_sha256"]==obs["source_report_sha256"]:
            reasons.add("REPLAYED_EXTERNAL_FORK_AUDIT")
        if obs["current_head_sha256"]==old["previous_head_sha256"]:
            reasons.add("REINTRODUCED_STALE_EXTERNAL_HEAD")
        if obs["current_head_sha256"]!=old["current_head_sha256"]:
            reasons.add("UNPROVEN_CROSS_EPOCH_FORK_HEAD_ORDER")
        if set(obs["ancestry_sha256"]) & set(old["ancestry_sha256"]):
            reasons.add("REUSED_CUSTODY_ANCESTRY")
        for a in old["claims"]:
            for b in obs["claims"]:
                for field,label in (
                    ("custodian_id","REUSED_CUSTODIAN_ID"),
                    ("retrieval_id","REUSED_RETRIEVAL_ID"),
                    ("acquisition_nonce_sha256","REPLAYED_ACQUISITION_NONCE"),
                    ("payload_sha256","REINTRODUCED_SIGNED_HIGHWATER_BYTES"),
                    ("signature_receipt_sha256","REUSED_SIGNATURE_RECEIPT"),
                    ("signer_pin","REUSED_SIGNER_PIN"),
                    ("signed_nonce_sha256","REPLAYED_SIGNED_NONCE")):
                    if a[field]==b[field]:reasons.add(label)
                if b["epoch_count"]<a["epoch_count"]:
                    reasons.add("REINTRODUCED_STALE_SIGNED_EPOCH")
                if (b["epoch_count"]==a["epoch_count"] and
                    b["head_sha256"]!=a["head_sha256"]):
                    reasons.add("CONFLICTING_HEAD_AT_SAME_EPOCH")
    return sorted(reasons)

def validate(history):
    need(isinstance(history,list) and len(history)<=CAP,
         "bounded immutable history required")
    head=ZERO
    for index,row in enumerate(history):
        need(isinstance(row,dict) and set(row)=={
            "domain","index","previous_sha256","observation",
            "retained_conflicts","authority_hold","entry_sha256"},
            "fork continuity row schema invalid")
        body={key:value for key,value in row.items() if key!="entry_sha256"}
        need(row["domain"]==DOMAIN and type(row["index"]) is int
             and row["index"]==index and row["previous_sha256"]==head
             and sha(row["entry_sha256"])==digest(body),
             "fork custody history predecessor/digest changed")
        validate_observation(row["observation"])
        need(row["retained_conflicts"]==correlations(history[:index],
             row["observation"]),"historical custody conflicts erased")
        need(row["authority_hold"] is True,"fork custody authority promotion")
        head=row["entry_sha256"]
    return head

def append(history,report):
    head=validate(history)
    need(len(history)<CAP,"append-only capacity reached: no overwrite")
    obs=observe(report)
    body={"domain":DOMAIN,"index":len(history),
          "previous_sha256":head,"observation":obs,
          "retained_conflicts":correlations(history,obs),"authority_hold":True}
    result=history+[{**body,"entry_sha256":digest(body)}]
    validate(result)
    return result

def checkpoint(history,pin,nonce):
    head=validate(history)
    need(bool(history),"empty fork history cannot be signed")
    return {"phase":"RUST-129","domain":DOMAIN,"epoch_count":len(history),
            "head_sha256":head,"history_sha256":digest(history),
            "conflicts_sha256":digest([
                {"index":r["index"],"flags":r["retained_conflicts"]}
                for r in history]),
            "signer_pin":sha(pin),"nonce_sha256":sha(nonce),
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,"fork_selected":False,
            "release_authorized":False,"recovery_authorized":False}

def verify_signed(history,signed,verifier=verify_key_and_signature):
    need(isinstance(signed,dict),"signed fork evidence highwater required")
    expected=checkpoint(history,sha(signed.get("signer_pin")),
                        sha(signed.get("nonce_sha256")))
    need(signed.get("payload")==expected,"signed history or conflict digest altered")
    receipt=verifier(signed.get("public_key"),signed.get("signature"),
                     expected["signer_pin"],canonical(expected))
    return expected,sha(receipt)

def audit(previous,current,prior_signed,new_signed,verifier=verify_key_and_signature):
    old=validate(previous);new=validate(current)
    need(bool(previous) and len(current)>len(previous)
         and current[:len(previous)]==previous,
         "historical fork rollback or rewrite")
    first,receipt_a=verify_signed(previous,prior_signed,verifier)
    last,receipt_b=verify_signed(current,new_signed,verifier)
    need(current[len(previous)]["previous_sha256"]==old,
         "signed fork checkpoint predecessor broken")
    need(first["signer_pin"]!=last["signer_pin"]
         and first["nonce_sha256"]!=last["nonce_sha256"],
         "reused signing identity or nonce")
    return {"phase":"RUST-129","domain":DOMAIN,"status":HOLD,
            "previous_head_sha256":old,"current_head_sha256":new,
            "previous_signature_receipt_sha256":receipt_a,
            "current_signature_receipt_sha256":receipt_b,
            "history_sha256":last["history_sha256"],
            "conflicts_sha256":last["conflicts_sha256"],
            "historical_fork_custody_retained":True,
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def missing():
    return {"phase":"RUST-129",
            "status":"HOLD_MISSING_PERSISTENT_SIGNED_FORK_AUDIT",
            "independent_external_custody_verified":False,
            "globally_authenticated_latest":False,
            "fork_selected":False,"recovery_authorized":False,
            "release_authorized":False,"live_gameplay_authorized":False}

def main():
    p=argparse.ArgumentParser()
    for field in ("previous","current","prior-signed","new-signed"):
        p.add_argument("--"+field)
    p.add_argument("--output",required=True)
    p.add_argument("--allow-hold-record",action="store_true")
    args=p.parse_args()
    sources=(args.previous,args.current,args.prior_signed,args.new_signed)
    need(all(sources) or not any(sources),"partial signed custody audit evidence")
    if all(sources):
        load=lambda path:json.loads(Path(path).read_text(encoding="utf-8"))
        result=audit(load(args.previous),load(args.current),
                     load(args.prior_signed),load(args.new_signed))
    else:result=missing()
    output=Path(args.output);output.parent.mkdir(parents=True,exist_ok=True)
    with output.open("x",encoding="utf-8") as stream:
        json.dump(result,stream,sort_keys=True,indent=2);stream.write("\n")
    print(json.dumps(result,sort_keys=True))
    if not args.allow_hold_record:
        raise SystemExit("RUST-129 HOLD: independently authenticated custody absent")
if __name__=="__main__":
    main()
